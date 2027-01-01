import type { Catalog } from "../../iam/src/policy-catalog.ts";
import { checkDraft, compareDrafts, withCases } from "./check.ts";
import { type Change, changeDraft, type File, NotChanged, readPage } from "./draft.ts";
import { caseFile, GENERATED, OWN, type OwnCase, readCases } from "./files.ts";
import { type Limits, NoAnswer, pack, type Question, simulate } from "./simulate.ts";
import { rangesOfRules } from "./text.ts";

// Everything the page can ask about a draft. It runs in a process of its own, see jobs.ts.

/** What each of them is given, after requests.ts has read it. */
export interface Given {
  files: File[];
  change?: Change;
  question?: Question;
  before?: File[];
  after?: File[];
  name?: string;
  own?: OwnCase[] | undefined;
}
interface Around {
  catalog: Catalog;
  limits: Limits;
}

function withPage(files: readonly File[], catalog: Catalog) {
  const { blocks, unread } = readPage(files, catalog);
  const places = new Map<string, [number, number][]>();
  for (const { name, text } of files)
    if (blocks.some(({ file }) => file === name)) places.set(name, rangesOfRules(text));
  const ranges = blocks.map(({ file, index }) => places.get(file)?.[index] ?? null);
  return { files, page: { blocks, unread, ranges } };
}
function cases({ files, own }: Given, catalog: Catalog) {
  const isOwn = ({ name }: File) => name === OWN;
  const tests = files.filter(({ name }) => name.endsWith("_test.yaml") && name !== GENERATED);
  const mine = files.find(isOwn);
  const written = mine ? readCases(mine) : [];
  if (!own)
    return {
      own: written ?? [],
      other: tests.filter((file) => !isOwn(file) || !written).map(({ name }) => name),
    };
  if (!written) throw new NotChanged(`${OWN} is written in another form. Rename it first`);
  let file: File;
  try {
    file = caseFile(OWN, own, "draft_1");
  } catch (error) {
    throw new NotChanged((error as Error).message);
  }
  if (own.length > 0 && !readCases(file))
    throw new NotChanged("These cases can't be told apart once they are written. Rename one");
  const rest = files.filter((one) => !isOwn(one));
  return withPage(own.length === 0 ? rest : [...rest, file], catalog);
}

/** What the page lists at most. A file can lead to very many lines, and very long ones. */
const MOST_LINES = 300;
const short = (line: string) => (line.length > 500 ? `${line.slice(0, 500)}…` : line);
function listed(lines: readonly string[]): string[] {
  const more = lines.length - MOST_LINES;
  return [...lines.slice(0, MOST_LINES).map(short), ...(more > 0 ? [`And ${more} more`] : [])];
}

const WORK = {
  read: async ({ files }: Given, { catalog }: Around) => withPage(files, catalog),
  change: async ({ files, change }: Given, { catalog }: Around) =>
    withPage(changeDraft(files, change as Change, catalog), catalog),
  cases: async (given: Given, { catalog }: Around) => cases(given, catalog),
  check: async ({ files }: Given, { catalog, limits }: Around) => {
    const { problems, warnings, ...rest } = await checkDraft(files, catalog, limits);
    const wrong = problems.length;
    return { ...rest, wrong, problems: listed(problems), warnings: listed(warnings) };
  },
  try: async ({ files, question }: Given, { catalog, limits }: Around) => {
    const [answer] = await simulate(files, [question as Question], catalog, limits);
    if (!answer) throw new NoAnswer("Cerbos gave no answer");
    return answer;
  },
  compare: async ({ before = [], after = [] }: Given, { catalog, limits }: Around) => {
    const { different, ran, warnings } = await compareDrafts(before, after, catalog, limits);
    const shown = different.slice(0, MOST_LINES).map((one) => ({ ...one, name: short(one.name) }));
    return { ran, changed: different.length, different: shown, warnings: listed(warnings) };
  },
  pack: async ({ files, name }: Given, { catalog, limits }: Around) => {
    const { problems } = await checkDraft(files, catalog, limits);
    if (problems.length > 0) return { problems: listed(problems) };
    try {
      return pack(withCases(files, catalog), catalog, name);
    } catch (error) {
      return { problems: [(error as Error).message] };
    }
  },
};
export type Work = keyof typeof WORK;
export async function perform(name: Work, given: Given, around: Around): Promise<object> {
  try {
    return await WORK[name](given, around);
  } catch (error) {
    // Both say why in words that were written for people.
    if (error instanceof NotChanged || error instanceof NoAnswer) return { refused: error.message };
    throw error;
  }
}
