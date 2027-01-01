// The policy workspace for a terminal and for CI, and "serve" for its page.
import { rename } from "node:fs/promises";
import { join, resolve } from "node:path";
import { defused } from "../../iam/src/plain.ts";
import { type Catalog, parseCatalog } from "../../iam/src/policy-catalog.ts";
import { readTexts } from "../../iam/src/policy-package.ts";
import { checkDraft, compareDrafts, WORDS, withCases } from "./check.ts";
import { GENERATED, question } from "./files.ts";
import { simulate } from "./simulate.ts";

async function catalogAt(path: string): Promise<Catalog> {
  const text = await Bun.file(path).text();
  try {
    return parseCatalog(text);
  } catch {
    throw new Error(`${path} is no catalog. Write one with: policy-tool catalog APPLICATIONS`);
  }
}
const OTHERS = "Other requests may be decided differently";

const commands: {
  usage: string;
  run: (args: string[]) => Promise<{ lines: string[]; ok?: boolean }>;
}[] = [
  {
    usage: "check FOLDER CATALOG",
    run: async ([path = "", catalog = ""]) => {
      const { problems, warnings, ran, unsure } = await checkDraft(
        await readTexts(path),
        await catalogAt(catalog),
      );
      return {
        ok: problems.length === 0,
        lines: [
          ...warnings.map((one) => `Warning: ${one}`),
          ...problems.map((one) => `Wrong: ${one}`),
          ...(unsure > 0
            ? [
                `${unsure} more were run only to look for missing signals. Nobody here can say what they should give`,
              ]
            : []),
          `${ran.made} made cases and ${ran.own} of your own were run. ${OTHERS}`,
        ],
      };
    },
  },
  {
    usage: "cases FOLDER CATALOG",
    run: async ([path = "", catalog = ""]) => {
      const made = withCases(await readTexts(path), await catalogAt(catalog)).find(
        ({ name }) => name === GENERATED,
      );
      if (!made) throw new Error("No case can be made from these rules");
      // Renamed into place, so that nothing is written through a link.
      const fresh = join(path, `.${GENERATED}.${crypto.randomUUID()}`);
      await Bun.write(fresh, made.text);
      await rename(fresh, join(path, GENERATED));
      return { lines: [`${GENERATED} is written. Pack the folder again`] };
    },
  },
  {
    usage: "try FOLDER CATALOG QUESTION",
    run: async ([path = "", catalog = "", file = ""]) => {
      const asked = question.safeParse(
        await Bun.file(file)
          .json()
          .catch(() => null),
      );
      if (!asked.success) throw new Error(`${file} is no question as IAM asks it`);
      const [answer] = await simulate(
        await readTexts(path),
        [asked.data as never],
        await catalogAt(catalog),
      );
      if (!answer) throw new Error("No answer");
      return {
        lines: [`Cerbos: ${WORDS[answer.cerbos]}`, `Login service: ${WORDS[answer.service]}`],
      };
    },
  },
  {
    usage: "compare OLD NEW CATALOG",
    run: async ([old = "", now = "", catalog = ""]) => {
      const { different, ran, warnings } = await compareDrafts(
        await readTexts(old),
        await readTexts(now),
        await catalogAt(catalog),
      );
      return {
        lines: [
          ...warnings.map((one) => `Warning: ${one}`),
          ...different.map(
            ({ name, before, after }) => `${name}: ${WORDS[before]}, now ${WORDS[after]}`,
          ),
          different.length === 0
            ? `No difference in the ${ran} cases that were run. ${OTHERS}`
            : `${different.length} of ${ran} cases are decided differently`,
        ],
      };
    },
  },
  {
    usage: "serve CONFIG",
    run: async ([path = ""]) => {
      const { serve } = await import("./serve.ts");
      await serve(path);
      return { lines: [] };
    },
  },
];

/** In the image paths start at the folder that was given to it, and not where the program runs. */
const at = (path: string) => resolve(process.env.WORKBENCH_FOLDER ?? ".", path);
const [name = "", ...given] = process.argv.slice(2);
const args = given.map(at);
const command = commands.find(
  ({ usage }) => usage.split(" ")[0] === name && usage.split(" ").length === args.length + 1,
);
if (!command) {
  console.error(`Usage:\n${commands.map(({ usage }) => `  ${usage}`).join("\n")}`);
  process.exit(2);
}
try {
  const { lines, ok = true } = await command.run(args);
  for (const line of lines) console.log(defused(line));
  if (!ok) process.exit(1);
} catch (error) {
  console.error(defused(error instanceof Error ? error.message : "Failed"));
  process.exit(1);
}
