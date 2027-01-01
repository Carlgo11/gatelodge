import { EXIT, type Exit } from "./terminal.ts";

export interface Finding {
  check: string;
  /** "cannot tell" also stands for a missing right or program. It is never "fine". */
  result: "fine" | "wrong" | "cannot tell";
  /** Without it, the finding is advice and does not change the exit code. */
  blocks: boolean;
  message: string;
  /** What another program said, a line each. */
  details?: string[];
  /** What this did not show, although someone could think so. */
  unproven?: string;
  /** For something wrong: what to do about it. */
  fix?: Fix;
}
export interface Fix {
  /** Which cause comes first when several things are wrong. */
  cause: keyof typeof CAUSES;
  next: string;
  /** A page of this project, with its heading. */
  docs: string;
}
/** In the order in which one follows from the other. */
export const CAUSES = {
  installation: 0,
  stopped: 1,
  start: 2,
  database: 3,
  certificate: 4,
  policies: 5,
  // That one of them does not run mostly follows from something above.
  service: 6,
  applications: 7,
  owners: 8,
  "sign-outs": 9,
  requests: 10,
  later: 11,
} as const;
type Extra = Partial<Pick<Finding, "blocks" | "details" | "unproven" | "fix">>;
const finding =
  (result: Finding["result"]) =>
  (check: string, message: string, extra: Extra = {}): Finding => ({
    check,
    result,
    blocks: true,
    message,
    ...extra,
  });
export const fine = finding("fine");
export const wrong = finding("wrong");
export const cannotTell = finding("cannot tell");

/** What a command did. Every string is one line. */
export interface Outcome {
  exit: Exit;
  lines: string[];
  data: unknown;
}
export function exitOf(findings: Finding[]): Exit {
  const has = (result: Finding["result"]) =>
    findings.some((found) => found.blocks && found.result === result);
  if (has("wrong")) return EXIT.wrong;
  return has("cannot tell") ? EXIT.cannotTell : EXIT.done;
}
export function report(findings: Finding[], more: string[] = [], data: object = {}): Outcome {
  const mark = ({ result, blocks }: Finding) =>
    result === "wrong" && !blocks ? "warning" : result;
  return {
    exit: exitOf(findings),
    lines: [
      ...findings.flatMap((found) => [
        `${mark(found).padEnd(11)}  ${found.check}: ${found.message}`,
        ...(found.details ?? []).map((line) => `${" ".repeat(13)}${line}`),
        ...(found.unproven ? [`${" ".repeat(13)}Not proven: ${found.unproven}`] : []),
      ]),
      ...more,
    ],
    data: { findings, ...data },
  };
}
