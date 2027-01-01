import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { z } from "zod";
import { defused } from "../../iam/src/plain.ts";
import type { PolicyInput } from "../../iam/src/policy.ts";
import type { Catalog } from "../../iam/src/policy-catalog.ts";
import { packTexts } from "../../iam/src/policy-package.ts";
import { betterEvidence, type Step } from "../../iam/src/policy-step.ts";
import { type File, isTest } from "./draft.ts";

// Asks Cerbos what a draft decides. It runs as a program that reads a folder and ends: there is no
// service to reach, to reload or to leave behind, and nothing of the real one is known here.

export type Question = PolicyInput;
/** What Cerbos says, and what the login service does then. */
export interface Answer {
  cerbos: "allow" | "deny";
  service: Step;
}
/** Cerbos gave no decision, and why. It is never shown as a denial. */
export class NoAnswer extends Error {}

export interface Limits {
  /** The program and what comes before the folder. */
  command: readonly string[];
  milliseconds: number;
}
export const CERBOS: Limits = { command: ["cerbos"], milliseconds: 10_000 };
const MAX_QUESTIONS = 4000;
const MAX_OUTPUT = 32 * 1024 * 1024;
/** Nothing of the surroundings reaches it, such as settings of its own or a secret. */
const ENVIRONMENT = { PATH: process.env.PATH ?? "", CERBOS_NO_TELEMETRY: "1" };

const details = z.object({
  success: z.object({ effect: z.string() }).optional(),
  failure: z.object({ actual: z.string() }).optional(),
});
const report = z.object({
  compileErrors: z
    .object({
      errors: z.array(
        z.object({
          file: z.string().default(""),
          error: z.string().default(""),
          description: z.string().default(""),
          position: z.object({ line: z.number().optional() }).optional(),
        }),
      ),
    })
    .optional(),
  suites: z
    .array(
      z.object({
        file: z.string(),
        error: z.string().optional(),
        testCases: z
          .array(
            z.object({
              name: z.string(),
              principals: z.array(
                z.object({
                  name: z.string(),
                  resources: z.array(
                    z.object({
                      name: z.string(),
                      actions: z.array(z.object({ name: z.string(), details })),
                    }),
                  ),
                }),
              ),
            }),
          )
          .default([]),
      }),
    )
    .default([]),
});
type Report = z.infer<typeof report>;

async function run(files: readonly File[], { command, milliseconds }: Limits): Promise<Report> {
  const folder = await mkdtemp(join(tmpdir(), "workbench-"));
  try {
    for (const { name, text } of files) await Bun.write(join(folder, name), text);
    const program = Bun.spawn([...command, "compile", "--output=json", "--no-color", folder], {
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
      env: ENVIRONMENT,
      timeout: milliseconds,
      killSignal: "SIGKILL",
      maxBuffer: MAX_OUTPUT,
    });
    const [out, error] = await Promise.all([
      new Response(program.stdout).text(),
      new Response(program.stderr).text(),
      program.exited,
    ]);
    if (program.signalCode)
      throw new NoAnswer("Cerbos took too long or said too much, and was stopped");
    try {
      return report.parse(JSON.parse(out));
    } catch {
      throw new NoAnswer(`Cerbos gave no answer. ${defused(error.slice(0, 300).trim())}`);
    }
  } catch (error) {
    if (error instanceof NoAnswer) throw error;
    throw new NoAnswer(`Cerbos can't be started: ${(error as Error).message}`);
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}
const requireCompiled = ({ compileErrors }: Report) => {
  if (!compileErrors) return;
  const reasons = compileErrors.errors.map(({ file, position, error, description }) =>
    defused(`${file}${position?.line ? `, line ${position.line}` : ""}: ${description || error}`),
  );
  throw new NoAnswer(`Cerbos refuses the files. ${reasons.slice(0, 5).join(". ")}`);
};

/** Packed as for a deployment, so every check that stops one is made here too. */
const PACKED = "draft_1";
export const pack = (files: readonly File[], catalog: Catalog, name = PACKED) =>
  packTexts(files, name, catalog.applications);

const principal = ({ actionsHere, boundProof, signals }: Question) => ({
  id: "person",
  roles: ["authenticated"],
  attr: { actionsHere, boundProof, signals },
});
/** Each question and, as in the login service, the same with a new passkey check. */
export async function simulate(
  files: readonly File[],
  questions: readonly Question[],
  catalog: Catalog,
  limits: Limits = CERBOS,
): Promise<Answer[]> {
  if (questions.length > MAX_QUESTIONS) throw new NoAnswer(`At most ${MAX_QUESTIONS} questions`);
  // Cerbos refuses a test without a question. The files are still checked.
  const { revision, files: packed } = pack(
    files.filter((file) => !isTest(file)),
    catalog,
  );
  if (questions.length === 0) {
    requireCompiled(await run(packed, limits));
    return [];
  }
  const asked = questions.flatMap((question, at) => {
    const better = betterEvidence(question.resource.kind, question.signals);
    return [
      { id: `q${at}`, question },
      ...(better ? [{ id: `b${at}`, question: { ...question, ...better } }] : []),
    ];
  });
  // One suite for each place, because Cerbos asks everyone in a test about everything in it.
  const groups = Map.groupBy(asked, ({ question: { resource, action } }) =>
    JSON.stringify([resource.kind, resource.application, resource.key, action]),
  );
  const suite = {
    name: "questions",
    principals: Object.fromEntries(asked.map(({ id, question }) => [id, principal(question)])),
    resources: Object.fromEntries(
      [...groups.keys()].map((key, at) => {
        const [kind, application, name] = JSON.parse(key);
        const attr = { application, key: name };
        return [`r${at}`, { id: "resource", kind, policyVersion: revision, attr }];
      }),
    ),
    tests: [...groups].map(([key, members], at) => {
      const [, , , action] = JSON.parse(key);
      const ids = members.map(({ id }) => id);
      return {
        name: `t${at}`,
        input: { principals: ids, resources: [`r${at}`], actions: [action] },
        expected: ids.map((id) => ({
          principal: id,
          resource: `r${at}`,
          actions: { [action]: "EFFECT_ALLOW" },
        })),
      };
    }),
  };
  const found = await run(
    [...packed, { name: "questions_test.yaml", text: JSON.stringify(suite) }],
    limits,
  );
  requireCompiled(found);
  const effects = new Map<string, "allow" | "deny">();
  for (const { testCases, error } of found.suites) {
    if (error) throw new NoAnswer(`Cerbos could not ask: ${defused(error)}`);
    for (const { principals } of testCases)
      for (const { name, resources } of principals) {
        const { success, failure } = resources[0]?.actions[0]?.details ?? {};
        const effect = failure?.actual ?? success?.effect;
        if (effect === "EFFECT_ALLOW" || effect === "EFFECT_DENY")
          effects.set(name, effect === "EFFECT_ALLOW" ? "allow" : "deny");
      }
  }
  return questions.map((question, at) => {
    const plain = effects.get(`q${at}`);
    if (!plain) throw new NoAnswer("Cerbos left out a question");
    const isEligible = question.actionsHere.includes(question.action);
    // Without a grant the service refuses before it asks anyone.
    const service = !isEligible
      ? "deny"
      : plain === "allow"
        ? "allow"
        : effects.get(`b${at}`) === "allow"
          ? "step_up"
          : "deny";
    return { cerbos: plain, service };
  });
}

export interface TestResult {
  file: string;
  count: number;
  /** What was asked, and what Cerbos said instead. */
  failed: string[];
}
/** Runs the test files of the draft as they are. */
export async function runTests(
  files: readonly File[],
  catalog: Catalog,
  limits: Limits = CERBOS,
): Promise<TestResult[]> {
  const found = await run(pack(files, catalog).files, limits);
  requireCompiled(found);
  return found.suites.map(({ file, error, testCases }) => {
    if (error) return { file, count: 0, failed: [defused(error)] };
    const answers = testCases.flatMap(({ name, principals }) =>
      principals.flatMap((one) =>
        one.resources.flatMap((resource) =>
          resource.actions.map((action) => ({
            what: defused(`${name}: ${one.name}, ${resource.name}, ${action.name}`),
            actual: action.details.failure?.actual,
          })),
        ),
      ),
    );
    const failed = answers.flatMap(({ what, actual }) =>
      actual ? [`${what}: ${actual === "EFFECT_ALLOW" ? "allowed" : "denied"}`] : [],
    );
    return { file, count: answers.length, failed };
  });
}
