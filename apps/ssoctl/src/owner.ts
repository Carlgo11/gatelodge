// The commands about owners. Those in the list below show a one-time code.
import {
  describeOwnerPasskeys,
  needsPasskeys,
  type OwnerPasskeys,
  readOwnerPasskeys,
} from "../../iam/src/operator-answers.ts";
import { commands, type Target } from "./cluster.ts";
import type { Outcome } from "./findings.ts";
import { type Operator, withOperator } from "./operator-job.ts";
import { EXIT, requirePerson, Stop, tell } from "./terminal.ts";

type Printed = ReturnType<typeof commands>;
const COMMANDS = {
  init: {
    operator: "init",
    unknown: ({ ssoctl }: Printed) => [
      `Run "${ssoctl("owner init")}" again. If it is refused because the installation is already initialized, the first one worked`,
      `Then "${ssoctl("owner rotate")}" gives a new code, and the lost one stops working`,
    ],
  },
  rotate: {
    operator: "rotate-bootstrap",
    unknown: ({ ssoctl }: Printed) => [
      `Run "${ssoctl("owner rotate")}" again. It gives a new code, and any earlier one stops working`,
    ],
  },
  add: {
    operator: "add-owner",
    unknown: ({ ssoctl }: Printed) => [
      `Run "${ssoctl("owner add")}" again. If it is refused because someone has that address, the first one worked`,
      `Then "${ssoctl("owner recover")}" gives a new code, and the lost one stops working`,
    ],
  },
  recover: {
    operator: "recover-owner",
    unknown: ({ ssoctl }: Printed) => [
      `Run "${ssoctl("owner recover")}" again. It gives a new code, and any earlier one stops working`,
      "The old passkeys of this owner may be gone already",
    ],
  },
};
export type OwnerCommand = keyof typeof COMMANDS;

export async function owner(name: OwnerCommand, asked: Target): Promise<Outcome> {
  // The pod sees a terminal even if this end is a file, so only this end can tell.
  if (!process.stdin.isTTY || !process.stdout.isTTY)
    throw new Stop(EXIT.usage, [
      "This shows a one-time code, so it runs only in a terminal, without > or |. Nothing was started",
    ]);
  const { operator, unknown } = COMMANDS[name];
  return withOperator(asked, "change", ({ target, inTerminal }) =>
    inTerminal(operator, unknown(commands(target))),
  );
}

const PASSKEYS = "owner-passkeys";
const numbers = async ({ read }: Operator): Promise<OwnerPasskeys> => {
  const { ownerPasskeys } = await read(PASSKEYS);
  if (ownerPasskeys) return ownerPasskeys;
  throw new Stop(EXIT.cannotTell, ["The operator did not say how many. Nothing was changed"]);
};
const done = (...lines: string[]): Outcome => ({ exit: EXIT.done, lines, data: {} });
/** Shows how many passkeys an owner needs, or changes it after showing what that means. */
export async function ownerPasskeys(asked: Target, text?: string): Promise<Outcome> {
  if (text === undefined)
    return withOperator(asked, "read", async (operator) =>
      done(...describeOwnerPasskeys(await numbers(operator))),
    );
  const wanted = readOwnerPasskeys(text);
  if (wanted === null)
    throw new Stop(EXIT.usage, ["An owner can need from 1 to 5 passkeys. Nothing was started"]);
  requirePerson("Run it in a terminal. Nothing was started");
  return withOperator(asked, "change", async (operator) => {
    const now = await numbers(operator);
    if (now.needed === wanted) return done(`Nothing to do. ${needsPasskeys(wanted)} already`);
    for (const line of describeOwnerPasskeys(now, wanted)) tell(line);
    await operator.confirm("Change it? [y/N]");
    await operator.change(
      [PASSKEYS, String(wanted), `--expect=${now.needed},${now.fewer[wanted - 1]}`],
      [`Look with "${commands(operator.target).ssoctl("owner passkeys")}", or run it again`],
    );
    return done(`Done. ${needsPasskeys(wanted)}`);
  });
}
