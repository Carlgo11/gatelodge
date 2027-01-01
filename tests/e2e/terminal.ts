import { ROOT, track } from "../integration/stack.ts";

/** Answers the operator's prompts in a pseudo-terminal and returns everything it printed. */
export async function inTerminal(
  command: string[],
  answers: string[] = [],
  env: Record<string, string> = {},
) {
  let screen = "";
  let asked = 0;
  const child = track(
    Bun.spawn(command, {
      cwd: ROOT,
      env: { ...process.env, ...env },
      terminal: {
        cols: 200,
        rows: 50,
        data(terminal, bytes) {
          screen += new TextDecoder().decode(bytes);
          const questions =
            screen.match(/(name|address|log|keys|application|this): ?|\[y\/N\] ?/g)?.length ?? 0;
          while (asked < Math.min(questions, answers.length))
            terminal.write(`${answers[asked++]}\n`);
        },
      },
    }),
  );
  const code = await child.exited;
  return { screen, code };
}
/** The one-time code the operator command printed. */
export function codeFrom(screen: string): string {
  const secret = /^\s+([A-Za-z0-9_-]{43})\s*$/m.exec(screen)?.[1];
  if (!secret) throw new Error("the operator command printed no code");
  return secret;
}
