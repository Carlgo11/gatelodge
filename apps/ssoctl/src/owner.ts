// The commands that show a one-time code.
import { commands, type Target } from "./cluster.ts";
import type { Outcome } from "./findings.ts";
import { withOperator } from "./operator-job.ts";
import { EXIT, Stop } from "./terminal.ts";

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
