import { createInterface } from "node:readline";
import { defused, isPlain } from "../../iam/src/plain.ts";

/** What this program answers with. Scripts rely on these numbers. */
export const EXIT = {
  done: 0,
  /** Refused, or something is wrong. */
  wrong: 1,
  usage: 2,
  cannotTell: 3,
  /** A command was started, and nobody knows how it ended. */
  unknown: 4,
  interrupted: 130,
} as const;
export type Exit = (typeof EXIT)[keyof typeof EXIT];

/** Ends the command. Each string is one line, so text from elsewhere cannot add one. */
export class Stop extends Error {
  override readonly name = "Stop";
  constructor(
    readonly exit: Exit,
    readonly lines: string[],
  ) {
    super(lines.join(" "));
  }
}

/** Text from a file, the cluster or another program can move the cursor or forge a line. */
export const oneLine = (text: string) => defused(text.replaceAll("\t", " "));
/** The output of another program, marked as such on every line. */
export const quoted = (text: string): string[] =>
  text
    .split(/\r?\n/)
    .filter((line) => line.trim() !== "")
    .slice(-20)
    .map((line) => `  | ${line}`);

/** JSON may hold letters that a terminal obeys. Escaped, they mean the same to a program. */
export const safeJson = (value: unknown) =>
  Array.from(JSON.stringify(value, null, 2), (letter) =>
    letter === "\n" || isPlain(letter)
      ? letter
      : Array.from(
          { length: letter.length },
          (_, at) => `\\u${letter.charCodeAt(at).toString(16).padStart(4, "0")}`,
        ).join(""),
  ).join("");

export const say = (line: string) => console.log(oneLine(line));
/** For people only, so that it is never mixed with the result. */
export const tell = (line: string) => console.error(oneLine(line));

/** For a change that somebody has to have seen first. Called before anything is started. */
export function requirePerson(instead: string): void {
  if (process.stdin.isTTY && process.stdout.isTTY && process.stderr.isTTY) return;
  throw new Stop(EXIT.usage, [`This asks before it changes anything. ${instead}`]);
}
/** One line from the terminal. Null at its end, or once the caller has had enough. */
export async function ask(question: string, enough: Promise<unknown>): Promise<string | null> {
  // The terminal goes on turning Ctrl-C into a signal, so the clean-up runs.
  const lines = createInterface({ input: process.stdin, terminal: false });
  process.stderr.write(`${oneLine(question)} `);
  try {
    return await new Promise((resolve) => {
      lines.once("line", resolve);
      lines.once("close", () => resolve(null));
      enough.then(() => resolve(null));
    });
  } finally {
    lines.close();
    process.stdin.pause();
  }
}

/** To the minute, because a certificate can be renewed twice on one day. */
export const dateOf = (at: number) =>
  `${new Date(at).toISOString().slice(0, 16).replace("T", " ")} UTC`;
