// Handles policy files outside the running service, and asks the policy service. It needs no database.
import { loadConfig, workloadTls } from "./config.ts";
import { POLICY_VERDICTS } from "./operator-answers.ts";
import { cerbosEvaluator } from "./policy.ts";
import { describeCatalog, readCatalog } from "./policy-catalog.ts";
import { copyPolicies, packPolicies, readPolicies } from "./policy-package.ts";
import { type Answer, type Asking, askUntilAnswered, judge } from "./policy-questions.ts";
import { startPolicies } from "./policy-start.ts";
import { sources } from "./sources.ts";

/** Without it, policies can name no application but the portal. */
const catalogAt = async (path: string | undefined) => (path ? readCatalog(path) : undefined);
async function ask(revision: string, asking: Asking): Promise<string> {
  const answers = await askUntilAnswered(asking);
  const { portal, granted, refused } = answers;
  const tell = (question: string, answer: Answer, yes: Answer) =>
    console.log(
      `${question}: ${answer === "unavailable" ? "no answer" : answer === yes ? "yes" : "no"}`,
    );
  tell("May an owner open the portal", portal, "allow");
  if (granted) tell("May someone with a grant open an application", granted, "allow");
  tell("Is someone without a grant refused", refused, "deny");
  const { problems, warnings } = judge(answers);
  for (const warning of warnings) console.error(`Warning: ${warning}`);
  if (problems.length > 0)
    throw new Error(`Policies ${revision} ${POLICY_VERDICTS.wrong}: ${problems.join(". ")}`);
  return `Policies ${revision} ${warnings.length > 0 ? POLICY_VERDICTS.strict : POLICY_VERDICTS.good}`;
}

const commands: { usage: string; run: (args: string[]) => Promise<string> }[] = [
  {
    usage: "pack FOLDER NAME [APPLICATIONS]",
    run: async ([folder = "", name = "", applications]) =>
      packPolicies(folder, name, await catalogAt(applications)),
  },
  {
    usage: "show FOLDER [APPLICATIONS]",
    run: async ([folder = "", applications]) =>
      (await readPolicies(folder, await catalogAt(applications))).revision,
  },
  {
    usage: "catalog APPLICATIONS [TIMEZONE]",
    run: async ([applications = "", timeZone = "UTC"]) =>
      describeCatalog(await readCatalog(applications), sources, timeZone).trimEnd(),
  },
  {
    // Stands in front of the policy service, which starts only with what this copied.
    usage: "copy FOLDER TARGET REVISION APPLICATIONS",
    run: async ([folder = "", target = "", revision = "", applications = ""]) => {
      const catalog = await readCatalog(applications);
      const { uncovered } = await copyPolicies(folder, target, revision, catalog);
      for (const kind of uncovered)
        console.error(`Warning: no policy for the kind ${kind}, so nobody can do anything in it`);
      return `Checked and copied ${revision}`;
    },
  },
  {
    // As the login service asks: with its files, its certificate and its way there.
    usage: "ask",
    run: async () => {
      const path = process.env.SSO_CONFIG;
      if (!path) throw new Error("SSO_CONFIG must name the configuration file");
      const config = await loadConfig(path);
      const { policyService, policyVersion, timeZone } = config;
      const { origin } = policyService;
      const tls = await workloadTls(config, policyService);
      const cerbos = cerbosEvaluator({ origin, revision: policyVersion, tls });
      const { evaluator, revision, clientIds, expected } = await startPolicies(config, cerbos);
      if ("problem" in expected)
        throw new Error(`The login service has no policies. ${expected.problem}`);
      return ask(revision, { evaluator, clientIds, timeZone });
    },
  },
  {
    usage: "ask ORIGIN REVISION APPLICATIONS [TIMEZONE]",
    run: async ([origin = "", revision = "", applications = "", timeZone = "UTC"]) => {
      const clientIds = (await readCatalog(applications)).map(({ clientId }) => clientId);
      return ask(revision, {
        evaluator: cerbosEvaluator({ origin, revision }),
        clientIds,
        timeZone,
      });
    },
  },
];

const [name = "", ...args] = process.argv.slice(2);
const command = commands.find(({ usage }) => {
  const [known, ...parts] = usage.split(" ");
  const needed = parts.filter((part) => !part.startsWith("["));
  return known === name && args.length >= needed.length && args.length <= parts.length;
});
if (!command) {
  console.error(`Usage:\n${commands.map(({ usage }) => `  ${usage}`).join("\n")}`);
  process.exit(2);
}
try {
  console.log(await command.run(args));
} catch (error) {
  console.error(error instanceof Error ? error.message : "Failed");
  process.exit(1);
}
